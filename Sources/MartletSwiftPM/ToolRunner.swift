import Foundation

#if canImport(Glibc)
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

/// Runs tools with Foundation's `Process`, resolving bare names through `PATH`.
public struct ProcessToolRunner: ToolRunner {
  public let timeout: Duration

  public init(timeout: Duration = .seconds(300)) {
    self.timeout = timeout
  }

  public func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
    let process = Process()
    process.executableURL = try Self.locate(executable)
    process.arguments = args
    process.currentDirectoryURL = cwd
    process.standardInput = FileHandle.nullDevice
    let stdout = Pipe()
    let stderr = Pipe()
    process.standardOutput = stdout
    process.standardError = stderr

    // Each pipe is drained on its own thread while the process runs, so a child that fills one
    // pipe's buffer never blocks waiting for us.
    let collected = Collected()
    let done = DispatchGroup()
    done.enter()
    process.terminationHandler = { _ in done.leave() }
    try process.run()
    let out = stdout.fileHandleForReading
    let err = stderr.fileHandleForReading
    done.enter()
    Thread.detachNewThread {
      collected.stdout = out.readDataToEndOfFile()
      done.leave()
    }
    done.enter()
    Thread.detachNewThread {
      collected.stderr = err.readDataToEndOfFile()
      done.leave()
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + Self.seconds(timeout)) {
      guard process.isRunning else { return }
      collected.markTimedOut()
      process.terminate()
      // A child that ignores SIGTERM is killed after a grace period.
      #if !os(Windows)
        DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
          if process.isRunning { kill(process.processIdentifier, SIGKILL) }
        }
      #endif
    }
    await withCheckedContinuation { continuation in
      done.notify(queue: .global()) { continuation.resume() }
    }
    if collected.timedOut { throw ToolRunnerError.timedOut(timeout) }
    if process.terminationReason == .uncaughtSignal { throw ToolRunnerError.signaled(process.terminationStatus) }
    return ToolOutput(status: process.terminationStatus, stdout: collected.stdout, stderr: collected.stderr)
  }

  private static func seconds(_ d: Duration) -> Double {
    Double(d.components.seconds) + Double(d.components.attoseconds) / 1e18
  }

  /// A name containing a path separator is used as is; a bare name is searched in `PATH`.
  static func locate(_ executable: String) throws -> URL {
    if executable.contains("/") || executable.contains("\\") {
      return URL(fileURLWithPath: executable)
    }
    #if os(Windows)
      let environment = ProcessInfo.processInfo.environment
      let path = environment["Path"] ?? environment["PATH"] ?? ""
      let separator: Character = ";"
      let names = executable.lowercased().hasSuffix(".exe") ? [executable] : [executable + ".exe"]
    #else
      let path = ProcessInfo.processInfo.environment["PATH"] ?? ""
      let separator: Character = ":"
      let names = [executable]
    #endif
    for directory in path.split(separator: separator) where !directory.isEmpty {
      for name in names {
        let candidate = URL(fileURLWithPath: String(directory), isDirectory: true).appendingPathComponent(name)
        if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
      }
    }
    throw ToolRunnerError.notFound(executable)
  }
}

/// `stdout` and `stderr` are written by the two reader threads and read only after the dispatch group
/// has completed. `timedOut` can race with completion, so it is locked.
private final class Collected: @unchecked Sendable {
  var stdout = Data()
  var stderr = Data()
  private let lock = NSLock()
  private var didTimeOut = false

  func markTimedOut() { lock.withLock { didTimeOut = true } }
  var timedOut: Bool { lock.withLock { didTimeOut } }
}
