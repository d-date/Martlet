import Foundation
import MartletCLI
import Testing

@Test func parsesFormats() throws {
  #expect(try FormatSpec(argument: "cyclonedx") == .cyclonedx(.v1_6))
  #expect(try FormatSpec(argument: "cyclonedx@1.6") == .cyclonedx(.v1_6))
  #expect(try FormatSpec(argument: "cyclonedx@1.5") == .cyclonedx(.v1_5))
  #expect(try FormatSpec(argument: "cyclonedx@1.7") == .cyclonedx(.v1_7))
  #expect(throws: (any Error).self) { try FormatSpec(argument: "cyclonedx@1.4") }
  #expect(try FormatSpec(argument: "spdx") == .spdx23)
  #expect(try FormatSpec(argument: "spdx@2.3") == .spdx23)
  #expect(try FormatSpec(argument: "spdx@3.0.1") == .spdx3)
  #expect(throws: (any Error).self) { try FormatSpec(argument: "spdx@3.0") }
}

/// swift-argument-parser's exit code for invalid usage: EX_USAGE on POSIX, ERROR_BAD_ARGUMENTS on Windows.
#if os(Windows)
  private let usageError: Int32 = 160
#else
  private let usageError: Int32 = 64
#endif

/// The built `martlet`: the test runner and the product share one build products directory.
private func martletBinary() throws -> URL {
  #if os(Windows)
    let name = "martlet.exe"
  #else
    let name = "martlet"
  #endif
  // On macOS the runner is inside an .xctest bundle (walk out of it); elsewhere the test binary sits in the directory.
  var directories = Bundle.allBundles.filter { $0.bundleURL.pathExtension == "xctest" }
    .map { $0.bundleURL.deletingLastPathComponent() }
  if let executable = Bundle.main.executableURL { directories.append(executable.deletingLastPathComponent()) }
  directories.append(URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent())
  // Last resort.
  directories.append(
    fixturesDirectory.deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent(".build/debug", isDirectory: true))
  let candidates = directories.map { $0.appendingPathComponent(name) }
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

/// - Parameters:
///   - sourceDateEpoch: `SOURCE_DATE_EPOCH` for the run; nil unsets it.
///   - nugetPackages: `NUGET_PACKAGES` for the run; by default a missing directory, so no run reads `~/.nuget/packages`.
///   - gradleUserHome: `GRADLE_USER_HOME` for the run; by default a missing directory, so the developer's
///     Gradle cache cannot change the output.
private func martlet(
  _ args: [String], sourceDateEpoch: String? = "0",
  nugetPackages: String = fixturesDirectory.appendingPathComponent("nuget/missing").path,
  gradleUserHome: String = fixturesDirectory.appendingPathComponent("gradle-pom/missing-home").path
) throws -> Run {
  let process = Process()
  process.executableURL = try martletBinary()
  process.arguments = args
  var environment = ProcessInfo.processInfo.environment
  environment["SOURCE_DATE_EPOCH"] = sourceDateEpoch
  environment["NUGET_PACKAGES"] = nugetPackages
  environment["GRADLE_USER_HOME"] = gradleUserHome
  process.environment = environment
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

@Test func gradleUserHomeDeclaresMavenLicenses() throws {
  let gradlePOM = fixturesDirectory.appendingPathComponent("gradle-pom")
  let run = try martlet(
    ["scan", gradlePOM.appendingPathComponent("project").path, "--no-swift", "--stdout"],
    gradleUserHome: gradlePOM.appendingPathComponent("home").path)
  #expect(run.status == 0, "\(run.stderr)")
  let bom = try #require(try JSONSerialization.jsonObject(with: run.stdout) as? [String: Any])
  let single = (bom["components"] as? [[String: Any]])?.first { $0["purl"] as? String == "pkg:maven/com.example/single@1.0" }
  #expect(single?["licenses"] as? [[String: String]] == [["expression": "Apache-2.0"]])
  #expect(run.stderr.contains("note: gradle.lockfile: Cached POMs of com.example:copies:1.0 declare different licenses"))
}

@Test func rejectsUnsupportedFormat() throws {
  let run = try martlet(["scan", mono, "--no-swift", "-f", "spdx@3.0"])
  #expect(run.status == usageError)
  #expect(run.stderr.contains("unsupported format: spdx@3.0"))
}

@Test func sourcePackagesMustBeADirectory() throws {
  let missing = try martlet(["scan", mono, "--no-swift", "--stdout", "--source-packages", mono + "/missing"])
  #expect(missing.status == usageError)
  #expect(missing.stderr.contains("--source-packages"))
  let file = try martlet(["scan", mono, "--no-swift", "--stdout", "--source-packages", mono + "/web/package.json"])
  #expect(file.status == usageError)
  // A directory is accepted, with --no-swift too: it is only read.
  #expect(try martlet(["scan", mono, "--no-swift", "--stdout", "--source-packages", mono + "/web"]).status == 0)
}

@Test func nugetPackagesIsReadFromTheEnvironment() throws {
  let licensed = fixturesDirectory.appendingPathComponent("repos/licensed").path
  func licenses(_ nugetPackages: String) throws -> Any? {
    let run = try martlet(["scan", licensed, "--no-swift", "--stdout"], nugetPackages: nugetPackages)
    #expect(run.status == 0, "\(run.stderr)")
    let bom = try JSONSerialization.jsonObject(with: run.stdout) as? [String: Any]
    let components = bom?["components"] as? [[String: Any]] ?? []
    return components.first { $0["name"] as? String == "Fixture.Expression" }?["licenses"]
  }
  #expect(try licenses(nugetPackagesFixture.path) as? [[String: String]] == [["expression": "MIT OR Apache-2.0"]])
  #expect(try licenses(fixturesDirectory.appendingPathComponent("nuget/missing").path) == nil)
}

/// Every CycloneDX version is written to `<name>.cdx.json`, so two in one run would overwrite each other.
@Test func rejectsTwoCycloneDXVersions() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", mono, "--no-swift", "-f", "cyclonedx@1.5", "-f", "cyclonedx@1.7", "-o", out.path])
  #expect(run.status == usageError)
  #expect(run.stderr.contains("only one CycloneDX version per run: 1.5, 1.7"))
  // The same version twice is one format.
  #expect(try martlet(["scan", mono, "--no-swift", "-f", "cyclonedx", "-f", "cyclonedx@1.6", "-o", out.path]).status == 0)
}

@Test func scanWritesCycloneDX17() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", mono, "--no-swift", "-f", "cyclonedx@1.7", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  let golden = fixturesDirectory.appendingPathComponent("golden/mono.cdx17.json")
  #expect(try Data(contentsOf: out.appendingPathComponent("mono.cdx.json")) == Data(contentsOf: golden))
}

@Test func scanWritesSpdx3File() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", mono, "--no-swift", "-f", "spdx@3.0.1", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  let golden = fixturesDirectory.appendingPathComponent("golden/mono.spdx3.json")
  #expect(try Data(contentsOf: out.appendingPathComponent("mono.spdx3.json")) == Data(contentsOf: golden))
}

/// SPDX 2.3 and 3.0.1 have different file names, so one run can write both.
@Test func spdx23AndSpdx3CanRunTogether() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", mono, "--no-swift", "-f", "spdx", "-f", "spdx@3.0.1", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  let golden = fixturesDirectory.appendingPathComponent("golden")
  #expect(try Data(contentsOf: out.appendingPathComponent("mono.spdx.json")) == Data(contentsOf: golden.appendingPathComponent("mono.spdx.json")))
  #expect(try Data(contentsOf: out.appendingPathComponent("mono.spdx3.json")) == Data(contentsOf: golden.appendingPathComponent("mono.spdx3.json")))
}

@Test func splitWritesOneFilePerProject() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", mono, "--no-swift", "--split", "-f", "cyclonedx", "-f", "spdx@3.0.1", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  let files = try FileManager.default.contentsOfDirectory(atPath: out.path).sorted()
  #expect(files == [
    "android-app.cdx.json", "android-app.spdx3.json", "desktop.cdx.json", "desktop.spdx3.json",
    "ios.cdx.json", "ios.spdx3.json", "server.cdx.json", "server.spdx3.json",
    "tools.cdx.json", "tools.spdx3.json", "web.cdx.json", "web.spdx3.json",
  ])
  let web = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: out.appendingPathComponent("web.cdx.json"))) as? [String: Any])
  let root = (web["metadata"] as? [String: Any])?["component"] as? [String: Any]
  #expect(root?["bom-ref"] as? String == "file:web")
}

@Test func splitOfATreeWithNoProjectWarns() throws {
  let repo = try makeTemporaryDirectory()
  let out = try makeTemporaryDirectory()
  defer {
    try? FileManager.default.removeItem(at: repo)
    try? FileManager.default.removeItem(at: out)
  }
  // Nothing is written, so the run says so instead of succeeding silently.
  let run = try martlet(["scan", repo.path, "--no-swift", "--split", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  #expect(run.stderr.hasPrefix("warning: "), "\(run.stderr)")
  #expect(try FileManager.default.contentsOfDirectory(atPath: out.path).isEmpty)
  #expect(try martlet(["scan", repo.path, "--no-swift", "--split", "-o", out.path, "--fail-on", "warning"]).status == 1)
}

@Test func splitRejectsStdout() throws {
  let run = try martlet(["scan", mono, "--no-swift", "--split", "--stdout"])
  #expect(run.status == usageError)
  #expect(run.stderr.contains("--split"))
}

@Test func splitFailsOnAnyIncompleteProject() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  #expect(try martlet(["scan", mono, "--no-swift", "--split", "-o", out.path, "--fail-on", "incomplete"]).status == 1)
  #expect(try martlet(["scan", mono, "--no-swift", "--split", "-o", out.path]).status == 0)
}

@Test func stdoutRequiresSingleFormat() throws {
  let run = try martlet(["scan", mono, "--no-swift", "--stdout", "-f", "cyclonedx", "-f", "spdx"])
  #expect(run.status == usageError)
}

@Test func failOnIncomplete() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  #expect(try martlet(["scan", mono, "--no-swift", "-o", out.path, "--fail-on", "incomplete"]).status == 1)
  #expect(try martlet(["scan", mono, "--no-swift", "-o", out.path]).status == 0)
}

@Test func ecosystemsListsEveryEcosystem() throws {
  let run = try martlet(["ecosystems"])
  #expect(run.status == 0)
  let lines = String(decoding: run.stdout, as: UTF8.self).split(whereSeparator: \.isNewline)
  let tableLines = Array(lines.prefix(7))
  try #require(tableLines.count == 7)
  #expect(
    tableLines.dropFirst().map { $0.split(separator: " ").first! }
      == ["swiftpm", "xcode", "npm", "gradle", "nuget", "go"])
  #expect(tableLines[3].contains("npm-shrinkwrap.json") && tableLines[3].contains("lockfileVersion 1-3"))
}

@Test func versionIsReported() throws {
  let version = String(decoding: try martlet(["--version"]).stdout, as: UTF8.self)
  #expect(version.trimmingCharacters(in: .newlines) == "0.1.0")
}

// MARK: - CBOM

private let cryptoFixture = fixturesDirectory.appendingPathComponent("repos/crypto").path

@Test func cbomFormat() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", cryptoFixture, "--no-swift", "-f", "cbom", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  let files = try FileManager.default.contentsOfDirectory(atPath: out.path).sorted()
  #expect(files == ["crypto.cbom.json"])
  let bom = try #require(
    JSONSerialization.jsonObject(
      with: Data(contentsOf: out.appendingPathComponent("crypto.cbom.json"))) as? [String: Any])
  #expect(bom["bomFormat"] as? String == "CycloneDX")
  #expect(bom["specVersion"] as? String == "1.6")
}

@Test func cbomSplitWritesOneCbomPerProject() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", mono, "--no-swift", "-f", "cbom", "--split", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  let files = try FileManager.default.contentsOfDirectory(atPath: out.path).sorted()
  #expect(files == [
    "android-app.cbom.json", "desktop.cbom.json", "ios.cbom.json", "server.cbom.json", "tools.cbom.json",
    "web.cbom.json",
  ])
}

@Test func parsesFormatCbom() throws {
  #expect(try FormatSpec(argument: "cbom") == .cbom)
  #expect(try FormatSpec(argument: "cbom@1.6") == .cbom)
  #expect(throws: (any Error).self) { try FormatSpec(argument: "cbom@1.5") }
}

@Test func outputPathThatIsAFileExitsTwo() throws {
  let dir = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: dir) }
  let file = dir.appendingPathComponent("not-a-directory")
  try Data().write(to: file)
  let run = try martlet(["scan", mono, "--no-swift", "-o", file.path])
  #expect(run.status == 2)
  #expect(run.stderr.hasPrefix("error: "))
  #expect(!run.stderr.contains("Error Domain="), "\(run.stderr)")
}

#if !os(Windows)
  /// `martlet scan .` writes into the checkout, where a symlink may already sit at the output name. The
  /// output replaces the link; it is not written through it to a file outside the checkout.
  @Test func outputReplacesASymlinkInsteadOfFollowingIt() throws {
    let dir = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: dir) }
    let repo = dir.appendingPathComponent("repo")
    try write(Data("{}".utf8), to: "package-lock.json", in: repo)
    let outside = dir.appendingPathComponent("outside")
    try Data("keep".utf8).write(to: outside)
    for suffix in ["cdx.json", "spdx.json"] {
      try FileManager.default.createSymbolicLink(
        at: repo.appendingPathComponent("repo.\(suffix)"), withDestinationURL: outside)
    }
    let run = try martlet(["scan", repo.path, "--no-swift", "-f", "cyclonedx", "-f", "spdx", "-o", repo.path])
    #expect(run.status == 0, "\(run.stderr)")
    #expect(try Data(contentsOf: outside) == Data("keep".utf8))
    for suffix in ["cdx.json", "spdx.json"] {
      let output = repo.appendingPathComponent("repo.\(suffix)").path
      let type = try FileManager.default.attributesOfItem(atPath: output)[.type] as? FileAttributeType
      #expect(type == .typeRegular)
    }
  }
#endif

@Test func writeFailureStillPrintsScanDiagnostics() throws {
  let repo = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: repo) }
  try write(Data("// swift\n".utf8), to: "App/Package.swift", in: repo)
  let file = repo.appendingPathComponent("not-a-directory")
  try Data().write(to: file)
  let run = try martlet(["scan", repo.path, "--no-swift", "-o", file.path, "--fail-on", "warning"])
  // The write failure decides the exit code, as before; the diagnostics found by the scan are not lost.
  #expect(run.status == 2)
  let lines = run.stderr.split(whereSeparator: \.isNewline).map(String.init)
  #expect(lines.count == 2, "\(run.stderr)")
  #expect(lines.first?.hasPrefix("warning: App/Package.swift: ") == true)
  #expect(lines.last?.hasPrefix("error: ") == true)
}

@Test func unsupportedLockfileFailsOnIncompleteOnly() throws {
  let repo = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: repo) }
  try write(Data(#"{"lockfileVersion": 4, "packages": {}}"#.utf8), to: "web/package-lock.json", in: repo)

  let plain = try martlet(["scan", repo.path, "--no-swift", "--stdout"])
  #expect(plain.status == 0)
  #expect(plain.stderr == "error: web/package-lock.json: Skipped: package-lock.json lockfileVersion 4 is not supported\n")
  let bom = try #require(JSONSerialization.jsonObject(with: plain.stdout) as? [String: Any])
  let compositions = try #require(bom["compositions"] as? [[String: Any]])
  #expect(compositions.map { $0["aggregate"] as? String } == ["unknown"])
  #expect(compositions.map { $0["assemblies"] as? [String] } == [["file:web"]])

  #expect(try martlet(["scan", repo.path, "--no-swift", "--stdout", "--fail-on", "incomplete"]).status == 1)
}

@Test func rejectsPathLikeNames() throws {
  for bad in ["", "a/b", "a\\b", ".", ".."] {
    #expect(try martlet(["scan", mono, "--no-swift", "--stdout", "--name", bad]).status == usageError, "\(bad)")
  }
}

@Test func diagnosticsGoToStderrSorted() throws {
  let repo = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: repo) }
  for dir in ["b", "a"] { try write(Data("// swift\n".utf8), to: "\(dir)/Package.swift", in: repo) }
  let run = try martlet(["scan", repo.path, "--no-swift", "--stdout"])
  #expect(run.status == 0)
  let lines = run.stderr.split(whereSeparator: \.isNewline).map(String.init)
  #expect(lines.count == 2, "\(run.stderr)")
  #expect(lines.allSatisfy { $0.hasPrefix("warning: ") })
  #expect(lines[0].hasPrefix("warning: a/Package.swift: "))
  #expect(lines[1].hasPrefix("warning: b/Package.swift: "))
  #expect(try martlet(["scan", repo.path, "--no-swift", "--stdout", "--fail-on", "warning"]).status == 1)
}

@Test func noSwiftRunsNoGitForTheTimestamp() throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent("martlet-git-\(UUID().uuidString)")
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: root) }
  // A repository whose HEAD commit time `--timestamp auto` would otherwise use.
  for args in [["init", "-q"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"]] {
    let git = Process()
    git.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    git.arguments = ["git", "-C", root.path] + args
    var environment = ProcessInfo.processInfo.environment
    environment["GIT_COMMITTER_DATE"] = "@1700000000 +0000"
    git.environment = environment
    git.standardOutput = FileHandle.nullDevice
    git.standardError = FileHandle.nullDevice
    // Without git there is nothing to test.
    guard (try? git.run()) != nil else { return }
    git.waitUntilExit()
    guard git.terminationStatus == 0 else { return }
  }

  let r = try martlet(["scan", root.path, "--no-swift", "--stdout"], sourceDateEpoch: nil)
  #expect(r.status == 0)
  let json = try #require(JSONSerialization.jsonObject(with: r.stdout) as? [String: Any])
  let metadata = try #require(json["metadata"] as? [String: Any])
  #expect(metadata["timestamp"] as? String == "1970-01-01T00:00:00Z")
}

#if !os(Windows)
  /// Tools run in their own process group, so a terminal's Ctrl-C reaches only Martlet. Martlet stops
  /// them itself, including what they started, and exits with 128 + the signal.
  @Test(arguments: [SIGINT, SIGTERM])
  func interruptStopsTheRunningTool(signal: Int32) async throws {
    let repo = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: repo) }
    try write(Data("// swift-tools-version: 6.0\n".utf8), to: "App/Package.swift", in: repo)
    try write(Data(#"{"pins": [], "version": 3}"#.utf8), to: "App/Package.resolved", in: repo)
    try write(
      Data(#"{"object": {"artifacts": [], "dependencies": [], "prebuilts": []}, "version": 7}"#.utf8),
      to: "App/.build/workspace-state.json", in: repo)
    // A `swift` that reports 6.4 and otherwise starts a long-running grandchild and waits for it.
    let pidFile = repo.appendingPathComponent("grandchild.pid")
    let tools = repo.appendingPathComponent("tools", isDirectory: true)
    try write(
      Data("""
        #!/bin/sh
        if [ "$1" = "--version" ]; then echo "Swift version 6.4.2 (swift-6.4.2-RELEASE)"; exit 0; fi
        sleep 60 & echo $! > '\(pidFile.path)'; wait
        """.utf8), to: "tools/swift", in: repo)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tools.appendingPathComponent("swift").path)

    let process = Process()
    process.executableURL = try martletBinary()
    process.arguments = ["scan", repo.path, "--stdout", "--exclude", "tools/**"]
    var environment = ProcessInfo.processInfo.environment
    environment["PATH"] = tools.path + ":" + (environment["PATH"] ?? "/usr/bin:/bin")
    process.environment = environment
    process.standardOutput = FileHandle.nullDevice
    let errors = Pipe()
    process.standardError = errors
    try process.run()
    var grandchild: pid_t?
    defer {
      if process.isRunning { kill(process.processIdentifier, SIGKILL) }
      if let grandchild { kill(grandchild, SIGKILL) }
    }
    for _ in 0..<100 where grandchild == nil {
      grandchild = (try? String(contentsOf: pidFile, encoding: .utf8))
        .flatMap { pid_t($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
      if grandchild == nil { try await Task.sleep(for: .milliseconds(100)) }
    }
    let started = try #require(grandchild, "the fake swift never started")

    kill(process.processIdentifier, signal)
    for _ in 0..<100 where process.isRunning { try await Task.sleep(for: .milliseconds(100)) }
    #expect(!process.isRunning)
    #expect(process.terminationReason == .exit)
    #expect(process.terminationStatus == 128 + signal)
    // The fallback warnings would only be about the tools Martlet killed itself.
    let stderr = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    #expect(stderr.isEmpty)
    var alive = true
    for _ in 0..<30 where alive {
      alive = kill(started, 0) == 0 && !isZombie(started)
      if alive { try await Task.sleep(for: .milliseconds(100)) }
    }
    #expect(!alive, "the tool's grandchild outlived the interrupt")
  }

  /// Starts `martlet scan --stdout` with standard output on a pipe nobody reads, and returns once Martlet
  /// is writing to it. The SBOM is far larger than a pipe holds, so Martlet is then stuck in a write that
  /// no cancellation ends, as it would be in any other long step that does not check for cancellation.
  private func startScanStuckInAWrite() async throws -> (repo: URL, process: Process, output: Pipe) {
    let repo = try makeTemporaryDirectory()
    let packages = (0..<2000).map { #", "node_modules/p\#($0)": {"version": "1.0.0"}"# }.joined()
    try write(
      Data(#"{"lockfileVersion": 3, "packages": {"": {"name": "app"}\#(packages)}}"#.utf8),
      to: "package-lock.json", in: repo)

    let process = Process()
    let output = Pipe()
    process.executableURL = try martletBinary()
    process.arguments = ["scan", repo.path, "--stdout", "--no-swift"]
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    var reader = pollfd(fd: output.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
    var writing = false
    for _ in 0..<100 where !writing { writing = poll(&reader, 1, 100) > 0 }
    if !writing { kill(process.processIdentifier, SIGKILL) }
    try #require(writing, "martlet never wrote the SBOM")
    return (repo, process, output)
  }

  /// A step that never checks for cancellation does not keep an interrupted Martlet running: after a
  /// short grace for stopping tools it exits with 128 + the signal.
  @Test(arguments: [SIGINT, SIGTERM])
  func interruptExitsPromptlyWhileTheScanIsStuck(signal: Int32) async throws {
    let (repo, process, output) = try await startScanStuckInAWrite()
    defer {
      if process.isRunning { kill(process.processIdentifier, SIGKILL) }
      try? output.fileHandleForReading.close()
      try? FileManager.default.removeItem(at: repo)
    }

    let start = ContinuousClock.now
    kill(process.processIdentifier, signal)
    for _ in 0..<100 where process.isRunning { try await Task.sleep(for: .milliseconds(100)) }
    try #require(!process.isRunning, "martlet kept waiting for the stuck scan")
    #expect(process.terminationReason == .exit)
    #expect(process.terminationStatus == 128 + signal)
    #expect(ContinuousClock.now - start < .seconds(5))
  }

  /// A second Ctrl-C ends Martlet at once, as it ends any other program, without waiting out the grace;
  /// so does a SIGTERM after a SIGINT, or the other way round.
  /// The gap stands for a person pressing Ctrl-C twice. Signals sent back to back are not covered:
  /// POSIX merges a standard signal with a pending one of the same kind, and on Linux a second signal
  /// that arrives before Dispatch delivers the first can be lost.
  @Test(arguments: [(SIGINT, SIGINT), (SIGINT, SIGTERM), (SIGTERM, SIGINT)])
  func secondInterruptEndsMartletAtOnce(first: Int32, second: Int32) async throws {
    let (repo, process, output) = try await startScanStuckInAWrite()
    defer {
      if process.isRunning { kill(process.processIdentifier, SIGKILL) }
      try? output.fileHandleForReading.close()
      try? FileManager.default.removeItem(at: repo)
    }

    let start = ContinuousClock.now
    kill(process.processIdentifier, first)
    // A blocking sleep: Task.sleep resumes only when the cooperative pool has a free thread, and under the
    // parallel suite that took over the 2 s grace, so Martlet had already exited when the second one came.
    usleep(300_000)
    let gap = ContinuousClock.now - start
    let runningAtSecond = process.isRunning
    kill(process.processIdentifier, second)
    for _ in 0..<100 where process.isRunning { try await Task.sleep(for: .milliseconds(100)) }
    try #require(!process.isRunning)
    let context: Comment = "status \(process.terminationStatus), second signal \(gap) after the first, running then: \(runningAtSecond)"
    #expect(process.terminationReason == .uncaughtSignal, context)
    #expect(process.terminationStatus == second, context)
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
#endif
