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

public struct ScanCommand: AsyncParsableCommand {
  public static let configuration = CommandConfiguration(
    commandName: "scan", abstract: "Scan a directory and write an SBOM.")

  @Argument(help: "Directory to scan.") var path: String = "."
  @Option(
    name: [.short, .long],
    help: "Output format: cyclonedx[@1.6] or spdx[@2.3]. Repeatable; default cyclonedx.")
  var format: [String] = []
  @Option(name: [.short, .customLong("output-dir")], help: "Directory the files are written to.")
  var outputDir: String = "."
  @Flag(help: "Write to standard output instead of a file (exactly one format).") var stdout = false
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
    if stdout && formats.count != 1 {
      throw ValidationError("--stdout needs exactly one format")
    }
    if let name, name.isEmpty || name.contains("/") || name.contains("\\") || name == "." || name == ".." {
      throw ValidationError("--name must be a plain file name: \(name)")
    }
  }

  /// Runtime failures (scan or write errors) exit 2, apart from --fail-on (1) and usage errors (64).
  public func run() async throws {
    do {
      try await scan()
    } catch let code as ExitCode {
      throw code
    } catch let error as ValidationError {
      throw error
    } catch {
      FileHandle.standardError.write(Data("error: \(plainDescription(error))\n".utf8))
      throw ExitCode(2)
    }
  }

  private func scan() async throws {
    let formats = try formats()
    let root = URL(fileURLWithPath: path, isDirectory: true).standardizedFileURL
    let rules = ExcludeRules(
      directoryNames: noDefaultExcludes ? [] : ExcludeRules.defaults.directoryNames, globs: exclude)
    let runner = ProcessToolRunner(timeout: .seconds(300))
    let options = ScanOptions(
      root: root, excludes: rules, useSwift: !noSwift, includeDev: includeDev, name: name)
    let document = try await Scanner(options: options, runner: runner).scan()
    // Printed before anything is written, so a write failure does not hide them.
    for line in Self.diagnosticLines(document.diagnostics) {
      FileHandle.standardError.write(Data((line + "\n").utf8))
    }

    let time = await resolveTimestamp(
      timestamp == .now ? .now : .auto, environment: ProcessInfo.processInfo.environment,
      // --no-swift promises that nothing from the repository runs, so git is not asked either.
      gitCommitTime: { noSwift ? nil : await Self.gitCommitTime(root) })
    let meta = DocumentMetadata(timestamp: time, toolVersion: martletVersion)

    let last = root.lastPathComponent
    let fileName = name ?? (last.isEmpty || last == "/" ? "sbom" : last)
    let outputURL = URL(fileURLWithPath: outputDir, isDirectory: true)
    if !stdout { try FileManager.default.createDirectory(at: outputURL, withIntermediateDirectories: true) }
    for spec in formats {
      let data: Data
      switch spec {
      case .cyclonedx(let version): data = try CycloneDXEncoder(version: version).encode(document, meta)
      case .spdx23: data = try SPDX23Encoder().encode(document, meta)
      }
      if stdout {
        FileHandle.standardOutput.write(data)
      } else {
        try data.write(to: outputURL.appendingPathComponent("\(fileName).\(spec.fileSuffix)"))
      }
    }

    if Self.shouldFail(failOn, document) { throw ExitCode(1) }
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
  static func shouldFail(_ failOn: FailOn, _ document: SBOMDocument) -> Bool {
    let incomplete = document.inventory.sections.contains { $0.completeness != .complete }
    switch failOn {
    case .none: return false
    case .incomplete: return incomplete
    case .warning: return incomplete || document.diagnostics.contains { $0.severity != .note }
    }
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
