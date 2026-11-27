import Foundation
import Subprocess

#if canImport(System)
  import System
#else
  import SystemPackage
#endif

#if canImport(Darwin)
  import Darwin
#elseif canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

public struct ToolOutput: Sendable, Equatable {
  public let status: Int32
  public let stdout: Data
  public let stderr: Data

  public init(status: Int32, stdout: Data, stderr: Data) {
    self.status = status
    self.stdout = stdout
    self.stderr = stderr
  }
}

/// Runs an external tool. Injected so tests can answer without a toolchain.
public protocol ToolRunner: Sendable {
  func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput
}

public enum ToolRunnerError: Error, Equatable, LocalizedError {
  case notFound(String)
  /// The tool ran longer than the runner's timeout and was killed.
  case timedOut(Duration)
  /// The tool was killed by a signal (POSIX) rather than exiting with a status.
  case signaled(Int32)

  public var errorDescription: String? {
    switch self {
    case .notFound(let tool): "\(tool) not found in PATH"
    case .timedOut(let limit): "timed out after \(limit.components.seconds) seconds"
    case .signaled(let signal): "killed by signal \(signal)"
    }
  }
}

/// Runs tools as child processes, resolving bare names through `PATH`.
public struct ProcessToolRunner: ToolRunner {
  public let timeout: Duration

  public init(timeout: Duration = .seconds(300)) {
    self.timeout = timeout
  }

  public func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
    let executableURL = try Self.locate(executable)
    // Nothing new starts once the scan is being stopped.
    try Task.checkCancellation()

    // Output goes to temporary files rather than pipes, so a grandchild that outlives the tool and
    // still holds its output cannot keep the run going.
    let outputDirectory = try makePrivateTemporaryDirectory(prefix: "martlet-")
    defer { try? FileManager.default.removeItem(at: outputDirectory) }
    let stdoutURL = outputDirectory.appendingPathComponent("stdout")
    let stderrURL = outputDirectory.appendingPathComponent("stderr")
    let stdout = try createPrivateFile(at: stdoutURL)
    defer { try? stdout.close() }
    let stderr = try createPrivateFile(at: stderrURL)
    defer { try? stderr.close() }

    #if os(Windows)
      // Stopping it ends the tool alone, as Foundation's Process did.
      let options = PlatformOptions()
    #else
      var options = PlatformOptions()
      // The tool gets its own process group, and stopping it (on timeout or when the scan's task is
      // cancelled) kills the whole group, so what the tool started does not outlive it. SIGKILL at
      // once: Subprocess stops escalating when the tool exits, which would spare a grandchild that
      // ignores SIGTERM.
      options.processGroupID = 0
      options.teardownSequence = [.send(signal: .kill, toProcessGroup: true, allowedDurationToNextStep: .zero)]
    #endif
    let timeout = self.timeout
    let status: TerminationStatus = try await withThrowingTaskGroup(of: TerminationStatus?.self) { group in
      group.addTask { [options] in
        try await Subprocess.run(
          .path(filePath(executableURL)), arguments: Arguments(args),
          workingDirectory: filePath(cwd), platformOptions: options,
          output: .fileDescriptor(stdout, closeAfterSpawningProcess: false),
          error: .fileDescriptor(stderr, closeAfterSpawningProcess: false)
        ).terminationStatus
      }
      group.addTask {
        try await Task.sleep(for: timeout)
        return nil
      }
      defer { group.cancelAll() }
      if let finished = try await group.next()! { return finished }
      // The deadline passed: cancelling the tool's task makes Subprocess stop it.
      group.cancelAll()
      #if !os(Windows)
        // A tool that exited on its own just before the deadline reports its code; a killed one, the
        // signal. On Windows a stopped tool exits with code 0, so the deadline alone decides.
        if case .exited(let code)?? = try? await group.next() { return .exited(code) }
      #endif
      throw ToolRunnerError.timedOut(timeout)
    }
    switch status {
    case .exited(let code):
      return ToolOutput(
        // Windows exit codes are unsigned.
        status: Int32(truncatingIfNeeded: code),
        stdout: (try? Data(contentsOf: stdoutURL)) ?? Data(),
        stderr: (try? Data(contentsOf: stderrURL)) ?? Data()
      )
    #if !os(Windows)
      case .signaled(let signal): throw ToolRunnerError.signaled(signal)
    #endif
    }
  }

  /// A name containing a path separator is used as is; a bare name is searched in `searchPath`, which
  /// defaults to `PATH`.
  static func locate(_ executable: String, searchPath: String? = nil) throws -> URL {
    if executable.contains("/") || executable.contains("\\") {
      return URL(fileURLWithPath: executable)
    }
    #if os(Windows)
      let environment = ProcessInfo.processInfo.environment
      let path = searchPath ?? environment["Path"] ?? environment["PATH"] ?? ""
      let separator: Character = ";"
      let names = executable.lowercased().hasSuffix(".exe") ? [executable] : [executable + ".exe"]
    #else
      let path = searchPath ?? ProcessInfo.processInfo.environment["PATH"] ?? ""
      let separator: Character = ":"
      let names = [executable]
    #endif
    for directory in path.split(separator: separator) where !directory.isEmpty {
      for name in names {
        let candidate = URL(fileURLWithPath: String(directory), isDirectory: true).appendingPathComponent(name)
        // A directory has the execute bit too, but cannot be run.
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: candidate.path, isDirectory: &isDirectory), !isDirectory.boolValue
        else { continue }
        if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
      }
    }
    throw ToolRunnerError.notFound(executable)
  }
}

/// A new directory under the temp directory that only the current user can open: on POSIX it is
/// created with mode 0700 in one step, so no other user can enter it before its mode is set.
func makePrivateTemporaryDirectory(prefix: String) throws -> URL {
  #if os(Windows)
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(prefix + UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
  #else
    var template = FileManager.default.temporaryDirectory.appendingPathComponent(prefix + "XXXXXX").path.utf8CString
    let created = template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }
    guard created != nil else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    return URL(fileURLWithPath: template.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }, isDirectory: true)
  #endif
}

/// Creates `url`, which must not exist, for writing; on POSIX with mode 0600 in one step.
func createPrivateFile(at url: URL) throws -> FileDescriptor {
  try FileDescriptor.open(
    filePath(url), .writeOnly, options: [.create, .exclusiveCreate, .closeOnExec],
    permissions: [.ownerReadWrite])
}

/// The native path of a file URL (with a drive letter and backslashes on Windows).
private func filePath(_ url: URL) -> FilePath {
  url.withUnsafeFileSystemRepresentation { FilePath(String(cString: $0!)) }
}
