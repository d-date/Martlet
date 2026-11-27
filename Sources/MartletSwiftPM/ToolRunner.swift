import Foundation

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

    // Output goes to temporary files rather than pipes. A pipe reader only sees EOF once every
    // holder of the write end exits, which includes grandchildren (such as a compiler the tool
    // started) that outlive it; with files, the run is over as soon as the tool itself exits.
    let outputDirectory = try makePrivateTemporaryDirectory(prefix: "martlet-")
    defer { try? FileManager.default.removeItem(at: outputDirectory) }
    let stdoutURL = outputDirectory.appendingPathComponent("stdout")
    let stderrURL = outputDirectory.appendingPathComponent("stderr")
    let stdout = try createPrivateFile(at: stdoutURL)
    let stderr = try createPrivateFile(at: stderrURL)
    defer {
      try? stdout.close()
      try? stderr.close()
    }

    #if os(Windows)
      let termination = try await runWithFoundation(executableURL, args, cwd: cwd, stdout: stdout, stderr: stderr)
    #else
      let termination = try await runSpawned(executableURL, args, cwd: cwd, stdout: stdout, stderr: stderr)
    #endif
    switch termination {
    case .timedOut: throw ToolRunnerError.timedOut(timeout)
    case .signaled(let signal): throw ToolRunnerError.signaled(signal)
    case .waitFailed(let code): throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    case .exited(let status):
      return ToolOutput(
        status: status,
        stdout: (try? Data(contentsOf: stdoutURL)) ?? Data(),
        stderr: (try? Data(contentsOf: stderrURL)) ?? Data()
      )
    }
  }

  #if os(Windows)
    private func runWithFoundation(
      _ executableURL: URL, _ args: [String], cwd: URL, stdout: FileHandle, stderr: FileHandle
    ) async throws -> Termination {
      let process = Process()
      process.executableURL = executableURL
      process.arguments = args
      process.currentDirectoryURL = cwd
      process.standardInput = FileHandle.nullDevice
      process.standardOutput = stdout
      process.standardError = stderr
      let outcome = Outcome()
      process.terminationHandler = { process in
        outcome.finish(
          process.terminationReason == .uncaughtSignal
            ? .signaled(process.terminationStatus) : .exited(process.terminationStatus))
      }
      let timeout = Self.seconds(self.timeout)
      return try await outcome.wait {
        try process.run()
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
          _ = outcome.timeOutIfRunning {
            process.terminate()
            return true
          }
        }
      }
    }
  #else
    /// Spawns the tool in its own process group. Foundation's `Process` is not used here: on Linux
    /// it detects exit through a socket the child inherits, so a grandchild that outlives the tool
    /// hides its exit, and it can only signal the tool itself, not what the tool started.
    private func runSpawned(
      _ executableURL: URL, _ args: [String], cwd: URL, stdout: FileHandle, stderr: FileHandle
    ) async throws -> Termination {
      #if canImport(Darwin)
        var actions: posix_spawn_file_actions_t? = nil
        var attributes: posix_spawnattr_t? = nil
      #else
        var actions = posix_spawn_file_actions_t()
        var attributes = posix_spawnattr_t()
      #endif
      posix_spawn_file_actions_init(&actions)
      defer { posix_spawn_file_actions_destroy(&actions) }
      posix_spawnattr_init(&attributes)
      defer { posix_spawnattr_destroy(&attributes) }
      posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
      posix_spawn_file_actions_adddup2(&actions, stdout.fileDescriptor, 1)
      posix_spawn_file_actions_adddup2(&actions, stderr.fileDescriptor, 2)
      posix_spawn_file_actions_addchdir_np(&actions, cwd.path)
      // The child starts with an empty signal mask and default handlers, like Foundation's `Process`;
      // otherwise a mask or ignored SIGTERM inherited from Martlet's host would survive into the tool.
      var noSignals = sigset_t()
      sigemptyset(&noSignals)
      var allSignals = sigset_t()
      sigfillset(&allSignals)
      posix_spawnattr_setsigmask(&attributes, &noSignals)
      posix_spawnattr_setsigdefault(&attributes, &allSignals)
      posix_spawnattr_setflags(
        &attributes, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))
      posix_spawnattr_setpgroup(&attributes, 0)

      let argv: [UnsafeMutablePointer<CChar>?] = ([executableURL.path] + args).map { strdup($0) } + [nil]
      defer { argv.forEach { free($0) } }
      var spawned: pid_t = 0
      let result = posix_spawn(&spawned, executableURL.path, &actions, &attributes, argv, environ)
      if result != 0 { throw NSError(domain: NSPOSIXErrorDomain, code: Int(result)) }
      let pid = spawned
      RunningTools.shared.insert(pid)

      let outcome = Outcome()
      let timeout = Self.seconds(self.timeout)
      return try await outcome.wait {
        Thread.detachNewThread {
          // Notice the exit without reaping: until `markLeaderExited` runs, the pid (and so the
          // process group id) cannot be reused, which keeps the kills below on the right group.
          var info = siginfo_t()
          // Fails with ECHILD when Martlet's host ignores SIGCHLD (children are then reaped by the
          // kernel); the exit status is lost, so the run must not pass for a successful one.
          guard Self.retryingEINTR({ waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) }) else {
            outcome.finish(.waitFailed(errno))
            return
          }
          // After a timeout, whatever the tool started is killed while the unreaped tool still
          // reserves the group id; a grandchild that ignored SIGTERM would otherwise survive.
          if outcome.markLeaderExited() { kill(-pid, SIGKILL) }
          RunningTools.shared.remove(pid)
          var status: Int32 = 0
          guard Self.retryingEINTR({ waitpid(pid, &status, 0) }) else {
            outcome.finish(.waitFailed(errno))
            return
          }
          // Martlet is exiting on a signal; the scan must not go on with the stopped tool's failure.
          if RunningTools.shared.wasInterrupted { return }
          // Decoded by hand: the W* macros are not imported into Swift.
          let signal = status & 0x7f
          outcome.finish(signal == 0 ? .exited((status >> 8) & 0xff) : .signaled(signal))
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
          // The whole group, so processes the tool started do not outlive the scan.
          guard
            outcome.timeOutIfRunning({
              // The waiter may not have recorded an exit that already happened; a tool that exited
              // before the deadline is not timed out. Non-blocking and non-reaping, so the pid stays ours.
              var info = siginfo_t()
              if waitid(P_PID, id_t(pid), &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_signo == SIGCHLD {
                return false
              }
              _ = kill(-pid, SIGTERM)
              return true
            })
          else { return }
          // A tool that ignores SIGTERM is killed, with its group, after a grace period.
          DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
            outcome.ifLeaderRunning { _ = kill(-pid, SIGKILL) }
          }
        }
      }
    }
  #endif

  #if !os(Windows)
    /// Makes SIGINT and SIGTERM stop the tools this process is running, then exit with 128 + the signal.
    /// Each tool runs in its own process group, so a terminal's Ctrl-C does not reach it. Call once,
    /// before running tools; later calls do nothing.
    public static func forwardTerminationSignals() {
      _ = signalSources
    }

    private static let signalSources = SignalSources([SIGINT, SIGTERM].map { sig in
      // Ignored, so the signal reaches the source instead of ending the process at once.
      signal(sig, SIG_IGN)
      let source = DispatchSource.makeSignalSource(signal: sig, queue: .global())
      source.setEventHandler {
        RunningTools.shared.interrupt()
        // Give the tools a moment to exit and be reaped, then kill whatever is left.
        for _ in 0..<40 where !RunningTools.shared.isEmpty { usleep(50_000) }
        RunningTools.shared.killAll()
        exit(128 + sig)
      }
      source.resume()
      return source
    })

    /// Repeats a wait call interrupted by a signal; returns whether it finally succeeded.
    private static func retryingEINTR(_ call: () -> Int32) -> Bool {
      while true {
        if call() != -1 { return true }
        if errno != EINTR { return false }
      }
    }
  #endif

  private static func seconds(_ d: Duration) -> Double {
    Double(d.components.seconds) + Double(d.components.attoseconds) / 1e18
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
func createPrivateFile(at url: URL) throws -> FileHandle {
  #if os(Windows)
    guard !FileManager.default.fileExists(atPath: url.path),
      FileManager.default.createFile(atPath: url.path, contents: nil)
    else { throw CocoaError(.fileWriteFileExists) }
    return try FileHandle(forWritingTo: url)
  #else
    let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  #endif
}

#if !os(Windows)
  /// The process groups of the tools running now. A group is listed from spawn until its leader has
  /// exited but before it is reaped, so its id cannot be reused while it is listed.
  private final class RunningTools: @unchecked Sendable {
    static let shared = RunningTools()
    private let lock = NSLock()
    private var groups: Set<pid_t> = []
    private var interrupted = false

    func insert(_ pid: pid_t) {
      lock.withLock {
        groups.insert(pid)
        if interrupted { _ = kill(-pid, SIGTERM) }
      }
    }

    /// After an interrupt, also kills what the tool left in its group (a grandchild that ignored SIGTERM).
    func remove(_ pid: pid_t) {
      lock.withLock {
        groups.remove(pid)
        if interrupted { _ = kill(-pid, SIGKILL) }
      }
    }

    var isEmpty: Bool { lock.withLock { groups.isEmpty } }
    var wasInterrupted: Bool { lock.withLock { interrupted } }

    func interrupt() {
      lock.withLock {
        interrupted = true
        for pid in groups { _ = kill(-pid, SIGTERM) }
      }
    }

    func killAll() {
      lock.withLock { for pid in groups { _ = kill(-pid, SIGKILL) } }
    }
  }
#endif

/// Keeps the signal sources alive for the process lifetime; they are never mutated after creation,
/// but DispatchSourceSignal is not Sendable on Linux.
private final class SignalSources: @unchecked Sendable {
  let sources: [any DispatchSourceSignal]
  init(_ sources: [any DispatchSourceSignal]) { self.sources = sources }
}

private enum Termination: Sendable {
  case exited(Int32)
  case signaled(Int32)
  case timedOut
  /// The exit status could not be collected (errno from the wait call).
  case waitFailed(Int32)
}

/// The tool's exit and the deadline race. A deadline that passes first turns the outcome into a
/// timeout; the caller is resumed once the tool has actually exited (after being killed).
private final class Outcome: @unchecked Sendable {
  private let lock = NSLock()
  private var continuation: CheckedContinuation<Termination, Never>?
  private var exited: Termination?
  private var didTimeOut = false
  private var leaderExited = false

  /// Runs `start` and waits for `finish`. A throwing `start` means the tool never ran.
  func wait(_ start: () throws -> Void) async throws -> Termination {
    try start()
    return await withCheckedContinuation { c in
      let ready: Termination? = lock.withLock {
        if let exited { return exited }
        continuation = c
        return nil
      }
      if let ready { c.resume(returning: ready) }
    }
  }

  /// The tool has exited but is not reaped yet. Returns whether the run had timed out.
  func markLeaderExited() -> Bool {
    lock.withLock {
      leaderExited = true
      return didTimeOut
    }
  }

  /// Runs `kill` while the tool is not known to have exited, and records the timeout when `kill`
  /// reports that it signalled the tool.
  func timeOutIfRunning(_ kill: () -> Bool) -> Bool {
    lock.withLock {
      if exited != nil || leaderExited { return false }
      guard kill() else { return false }
      didTimeOut = true
      return true
    }
  }

  func ifLeaderRunning(_ body: () -> Void) {
    lock.withLock { if !leaderExited { body() } }
  }

  func finish(_ termination: Termination) {
    let (c, result): (CheckedContinuation<Termination, Never>?, Termination) = lock.withLock {
      let result = didTimeOut ? .timedOut : termination
      exited = result
      defer { continuation = nil }
      return (continuation, result)
    }
    c?.resume(returning: result)
  }
}
