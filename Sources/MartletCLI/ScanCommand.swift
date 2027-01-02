import ArgumentParser
import Foundation
import Martlet
import MartletCatalogers
import MartletEncoders
import MartletModel
import MartletSwiftPM



enum FailOn: String, ExpressibleByArgument, CaseIterable {
  case none, incomplete, warning
}

enum TimestampOption: String, ExpressibleByArgument, CaseIterable {
  case auto, now
}

public struct ScanCommand: AsyncParsableCommand, Sendable {
  public static let configuration = CommandConfiguration(
    commandName: "scan", abstract: "Scan a directory and write an SBOM.")

  @Argument(help: "Directory to scan.") var path: String = "."
  @Option(
    name: [.short, .long],
    help: "Output format: cyclonedx[@1.5|@1.6|@1.7], spdx[@2.3|@3.0.1], cbom[@1.6], or github. Repeatable; default cyclonedx (1.6).")
  var format: [String] = []
  @Option(name: [.short, .customLong("output-dir")], help: "Directory the files are written to.")
  var outputDir: String = "."
  @Flag(help: "Write to standard output instead of a file (exactly one format).") var stdout = false
  @Flag(help: "Write one SBOM per project, named after its path.") var split = false
  @Option(help: "Glob of paths to skip (*, **, ?). Repeatable.") var exclude: [String] = []
  @Flag(help: "Do not skip the built-in directories such as node_modules and .build.")
  var noDefaultExcludes = false
  @Flag(help: "Read Package.resolved instead of asking the Swift toolchain.") var noSwift = false
  @Option(help: "Name of the top-level component and of the output files.") var name: String?
  @Flag(help: "Include development dependencies.") var includeDev = false
  @Option(help: "Timestamp source: auto (SOURCE_DATE_EPOCH, git commit unless --no-swift, epoch) or now.")
  var timestamp: TimestampOption = .auto
  @Option(help: "Exit with 1 when the scan is incomplete or has warnings or errors: none, incomplete, warning.")
  var failOn: FailOn = .none
  @Option(
    help: ArgumentHelp(
      "Xcode SourcePackages directory to read package license files from.",
      discussion: "The directory holding checkouts/ and workspace-state.json, such as the one given to "
        + "xcodebuild -clonedSourcePackagesDirPath. It is only read, so it works with --no-swift.",
      valueName: "dir"))
  var sourcePackages: String?

  public init() {}

  /// Parsed formats in the order given, without repeats; `cyclonedx` when none were given.
  func formats() throws -> [FormatSpec] {
    var result: [FormatSpec] = []
    for spec in try (format.isEmpty ? ["cyclonedx"] : format).map({ try FormatSpec(argument: $0) })
    where !result.contains(spec) {
      result.append(spec)
    }
    return result
  }

  public func validate() throws {
    let formats = try formats()
    if stdout && split {
      throw ValidationError("--split writes one file per project, so it cannot be used with --stdout")
    }
    if stdout && formats.count != 1 {
      throw ValidationError("--stdout needs exactly one format")
    }
    // Every CycloneDX version is written to the same file name.
    let cycloneDX = formats.compactMap { if case .cyclonedx(let version) = $0 { version } else { nil } }
    if cycloneDX.count > 1 {
      throw ValidationError(
        "only one CycloneDX version per run: \(cycloneDX.sorted().map(\.rawValue).joined(separator: ", "))")
    }
    if let name, name.isEmpty || name.contains("/") || name.contains("\\") || name == "." || name == ".." {
      throw ValidationError("--name must be a plain file name: \(name)")
    }
    if let sourcePackages {
      var isDirectory: ObjCBool = false
      guard FileManager.default.fileExists(atPath: sourcePackages, isDirectory: &isDirectory), isDirectory.boolValue
      else { throw ValidationError("--source-packages must be a directory: \(sourcePackages)") }
    }
  }

  /// Runtime failures (scan or write errors) exit 2, apart from --fail-on (1) and usage errors (64).
  public func run() async throws {
    do {
      try await scanUntilInterrupted()
    } catch let code as ExitCode {
      throw code
    } catch let error as ValidationError {
      throw error
    } catch {
      FileHandle.standardError.write(Data("error: \(plainDescription(error))\n".utf8))
      throw ExitCode(2)
    }
  }

  /// Tools run in their own process group, so a terminal's Ctrl-C reaches only Martlet. On SIGINT or
  /// SIGTERM the scan's task is cancelled, which kills the running tool's group, and Martlet exits
  /// with 128 + the signal once the scan stops or after a short grace, whichever comes first; a second
  /// signal ends it at once. On Windows, Ctrl-C reaches the tools through the shared console and ends
  /// Martlet with them.
  private func scanUntilInterrupted() async throws {
    #if os(Windows)
      try await scan()
    #else
      let (signals, received) = AsyncStream.makeStream(of: Int32.self)
      let handled = [SIGINT, SIGTERM]
      // Both sources share one serial queue, so the first signal is told apart from later ones here,
      // as it arrives, rather than after the handling task gets to run.
      let queue = DispatchQueue(label: "martlet.signals")
      nonisolated(unsafe) var interrupted = false
      let sources = handled.map { sig in
        // Ignored, so the signal reaches the source instead of ending the process at once.
        signal(sig, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: sig, queue: queue)
        source.setEventHandler {
          // A second one, of either kind, ends the process at once, also when it came before the
          // first was handled (where the platform counts both, the source's data says so).
          for other in handled { signal(other, SIG_DFL) }
          if interrupted || source.data > 1 { raise(sig) }
          interrupted = true
          received.yield(sig)
        }
        source.resume()
        return source
      }
      defer { sources.forEach { $0.cancel() } }
      let scanning = Task { try await self.scan() }
      let interruption = Task { () -> Int32? in
        guard let sig = await signals.first(where: { _ in true }) else { return nil }
        scanning.cancel()
        // Time for Subprocess to stop the running tool. Walking and parsing do not check for
        // cancellation, so the scan is not waited for beyond it.
        try? await Task.sleep(for: .seconds(2))
        if !Task.isCancelled { Self.exit(withError: ExitCode(128 + sig)) }
        return sig
      }
      let result = await scanning.result
      // Cancelling ends the wait for a signal, or the grace once one came.
      interruption.cancel()
      if let signal = await interruption.value { throw ExitCode(128 + signal) }
      try result.get()
    #endif
  }

  private func scan() async throws {
    let formats = try formats()
    let root = URL(fileURLWithPath: path, isDirectory: true).standardizedFileURL
    let rules = ExcludeRules(
      directoryNames: noDefaultExcludes ? [] : ExcludeRules.defaults.directoryNames, globs: exclude,
      skipsMarkedDirectories: !noDefaultExcludes)
    let runner = ProcessToolRunner(timeout: .seconds(300))
    let nugetPackages = ProcessInfo.processInfo.environment["NUGET_PACKAGES"].flatMap { $0.isEmpty ? nil : $0 }
    let options = ScanOptions(
      root: root, excludes: rules, useSwift: !noSwift, includeDev: includeDev, name: name,
      sourcePackages: sourcePackages.map { URL(fileURLWithPath: $0, isDirectory: true).standardizedFileURL },
      nugetPackages: nugetPackages.map { URL(fileURLWithPath: $0, isDirectory: true).standardizedFileURL }
        ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".nuget/packages", isDirectory: true),
      gradleUserHome: Self.gradleUserHome(ProcessInfo.processInfo.environment),
      detectCrypto: formats.contains(.cbom))
    let scanner = Scanner(options: options, runner: runner)
    // Each document with the file name stem it is written under.
    let documents: [(stem: String, document: SBOMDocument)]
    let diagnostics: [Diagnostic]
    if split {
      let result = try await scanner.scanSplit()
      let slugs = outputSlugs(result.documents.map(\.project))
      documents = result.documents.map { (slugs[$0.project]!, $0.document) }
      diagnostics = result.diagnostics
    } else {
      let document = try await scanner.scan()
      documents = [(options.rootName, document)]
      diagnostics = document.diagnostics
    }
    // An interrupted scan's fallbacks are about the tools Martlet stopped itself, so they are not shown.
    try Task.checkCancellation()
    // Printed before anything is written, so a write failure does not hide them.
    for line in Self.diagnosticLines(diagnostics) {
      FileHandle.standardError.write(Data((line + "\n").utf8))
    }

    let time = await resolveTimestamp(
      timestamp == .now ? .now : .auto, environment: ProcessInfo.processInfo.environment,
      // --no-swift promises that nothing from the repository runs, so git is not asked either.
      gitCommitTime: { noSwift ? nil : await Self.gitCommitTime(root) })
    let meta = DocumentMetadata(timestamp: time, toolVersion: martletVersion)
    // An interrupted scan writes nothing.
    try Task.checkCancellation()

    let outputURL = URL(fileURLWithPath: outputDir, isDirectory: true)
    if !stdout { try FileManager.default.createDirectory(at: outputURL, withIntermediateDirectories: true) }
    for (stem, document) in documents {
      for spec in formats {
        // An interrupted scan writes nothing more.
        try Task.checkCancellation()
        let data: Data
        switch spec {
        case .cyclonedx(let version): data = try CycloneDXEncoder(version: version).encode(document, meta)
        case .spdx23: data = try SPDX23Encoder().encode(document, meta)
        case .spdx3: data = try SPDX3Encoder().encode(document, meta)
        case .cbom: data = try CBOMEncoder().encode(document, meta)
        case .github: data = try GitHubSnapshotEncoder().encode(document, meta)
        }
        if stdout {
          FileHandle.standardOutput.write(data)
        } else {
          // Written to a temporary file and renamed over the output, so a symlink already at the output path
          // (as a checkout may hold where `martlet scan .` writes) is replaced, not followed out of the directory.
          try data.write(to: outputURL.appendingPathComponent("\(stem).\(spec.fileSuffix)"), options: .atomic)
        }
      }
    }

    let sections = documents.flatMap(\.document.inventory.sections)
    if Self.shouldFail(failOn, sections: sections, diagnostics: diagnostics) { throw ExitCode(1) }
  }

  /// `<severity>: <source>: <message>` lines in a stable order (source, message, severity).
  static func diagnosticLines(_ diagnostics: [Diagnostic]) -> [String] {
    diagnostics.map { d -> (String, String, String) in
      let label = switch d.severity {
      case .note: "note"
      case .warning: "warning"
      case .error: "error"
      }
      let source = d.source?.string
      return (source ?? "", d.message, source.map { "\(label): \($0): \(d.message)" } ?? "\(label): \(d.message)")
    }
    .sorted { ($0.0, $0.1, $0.2) < ($1.0, $1.1, $1.2) }
    .map(\.2)
  }

  /// Each level fails on everything the level before it fails on.
  static func shouldFail(_ failOn: FailOn, sections: [Inventory.Section], diagnostics: [Diagnostic]) -> Bool {
    let incomplete = sections.contains { $0.completeness != .complete }
    switch failOn {
    case .none: return false
    case .incomplete: return incomplete
    case .warning: return incomplete || diagnostics.contains { $0.severity != .note }
    }
  }

  /// `GRADLE_USER_HOME` when it is set and not empty, as Gradle reads it, else `.gradle` in the home directory.
  static func gradleUserHome(_ environment: [String: String]) -> URL {
    if let dir = environment["GRADLE_USER_HOME"], !dir.isEmpty {
      return URL(fileURLWithPath: dir, isDirectory: true).standardizedFileURL
    }
    return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".gradle", isDirectory: true)
  }

  /// HEAD commit time of the repository at `root`; any failure (no git, not a repository) gives nil.
  static func gitCommitTime(_ root: URL) async -> Date? {
    let runner = ProcessToolRunner(timeout: .seconds(10))
    guard
      let out = try? await runner.run("git", ["-C", root.path, "log", "-1", "--format=%ct"], cwd: root),
      out.status == 0,
      let seconds = Int64(String(decoding: out.stdout, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    else { return nil }
    return Date(timeIntervalSince1970: TimeInterval(seconds))
  }
}
