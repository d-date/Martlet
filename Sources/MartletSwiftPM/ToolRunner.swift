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

    // Output goes to temporary files rather than pipes. A pipe reader only sees EOF once every
    // holder of the write end exits, which includes grandchildren (such as a compiler the tool
    // started) that outlive it; with files, the run is over as soon as the tool itself exits.
    let outputDirectory = FileManager.default.temporaryDirectory
      .appendingPathComponent("martlet-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: outputDirectory) }
    let stdoutURL = outputDirectory.appendingPathComponent("stdout")
    let stderrURL = outputDirectory.appendingPathComponent("stderr")
    FileManager.default.createFile(atPath: stdoutURL.path, contents: nil)
    FileManager.default.createFile(atPath: stderrURL.path, contents: nil)
    let stdout = try FileHandle(forWritingTo: stdoutURL)
    let stderr = try FileHandle(forWritingTo: stderrURL)
    defer {
      try? stdout.close()
      try? stderr.close()
    }
    process.standardOutput = stdout
    process.standardError = stderr

    let outcome = Outcome()
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
      outcome.setContinuation(continuation)
      process.terminationHandler = { _ in outcome.finish() }
      do {
        try process.run()
      } catch {
        outcome.fail(error)
        return
      }
      DispatchQueue.global().asyncAfter(deadline: .now() + Self.seconds(timeout)) {
        guard process.isRunning else { return }
        // Recorded before the kill so the termination it causes is reported as a timeout.
        outcome.markTimedOut()
        process.terminate()
        // A child that ignores SIGTERM is killed after a grace period.
        #if !os(Windows)
          DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
          }
        #endif
      }
    }
    if let error = outcome.launchError { throw error }
    if outcome.timedOut { throw ToolRunnerError.timedOut(timeout) }
    if process.terminationReason == .uncaughtSignal { throw ToolRunnerError.signaled(process.terminationStatus) }
    return ToolOutput(
      status: process.terminationStatus,
      stdout: (try? Data(contentsOf: stdoutURL)) ?? Data(),
      stderr: (try? Data(contentsOf: stderrURL)) ?? Data()
    )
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

/// The tool's exit and the deadline race. The first to arrive decides the outcome; the caller is
/// resumed once the tool has exited (after being killed, on timeout).
private final class Outcome: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Void, Never>?
  private var resumed = false
  private var didTimeOut = false
  private var error: Error?

  func setContinuation(_ c: CheckedContinuation<Void, Never>) { lock.withLock { continuation = c } }

  /// Records the timeout; the caller is resumed when the killed tool's termination arrives.
  func markTimedOut() { lock.withLock { if !resumed { didTimeOut = true } } }

  func finish() { resume() }

  func fail(_ e: Error) {
    lock.withLock { error = e }
    resume()
  }

  private func resume() {
    let c: CheckedContinuation<Void, Never>? = lock.withLock {
      if resumed { return nil }
      resumed = true
      defer { continuation = nil }
      return continuation
    }
    c?.resume()
  }

  var timedOut: Bool { lock.withLock { didTimeOut } }
  var launchError: Error? { lock.withLock { error } }
}
