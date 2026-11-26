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
    let exited = DispatchGroup()
    exited.enter()
    process.terminationHandler = { _ in exited.leave() }
    try process.run()
    let out = stdout.fileHandleForReading
    let err = stderr.fileHandleForReading
    let drained = DispatchGroup()
    drained.enter()
    Thread.detachNewThread {
      collected.stdout = out.readDataToEndOfFile()
      drained.leave()
    }
    drained.enter()
    Thread.detachNewThread {
      collected.stderr = err.readDataToEndOfFile()
      drained.leave()
    }
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
      collected.setContinuation(continuation)
      exited.notify(queue: .global()) {
        drained.notify(queue: .global()) { collected.finish(timedOut: false) }
      }
      DispatchQueue.global().asyncAfter(deadline: .now() + Self.seconds(timeout)) {
        // The readers block until every holder of the pipes exits, which includes grandchildren
        // (such as a compiler the tool started) that outlive it. Past the deadline, stop waiting
        // for output and wait only for the tool itself.
        guard collected.markTimedOut() else { return }
        if process.isRunning {
          process.terminate()
          // A child that ignores SIGTERM is killed after a grace period.
          #if !os(Windows)
            DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
              if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            }
          #endif
        }
        exited.notify(queue: .global()) { collected.finish(timedOut: true) }
      }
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

/// `stdout` and `stderr` are written by the two reader threads and read only after the run has
/// finished without timing out. Completion and the deadline race, so the outcome is locked and the
/// continuation is resumed exactly once.
private final class Collected: @unchecked Sendable {
  var stdout = Data()
  var stderr = Data()
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Void, Never>?
  private var finished = false
  private var didTimeOut = false

  func setContinuation(_ c: CheckedContinuation<Void, Never>) { lock.withLock { continuation = c } }

  /// Records the timeout unless the run already finished; returns whether it did.
  func markTimedOut() -> Bool {
    lock.withLock {
      if finished { return false }
      didTimeOut = true
      return true
    }
  }

  /// Resumes the waiting caller. Normal completion is ignored once the deadline has passed.
  func finish(timedOut: Bool) {
    let c: CheckedContinuation<Void, Never>? = lock.withLock {
      if finished || didTimeOut != timedOut { return nil }
      finished = true
      defer { continuation = nil }
      return continuation
    }
    c?.resume()
  }

  var timedOut: Bool { lock.withLock { didTimeOut } }
}
